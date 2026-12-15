// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// NodeImpl::best_share_hash() keeps the tracker's reader discipline (port of
// LTC #2150, best_share_hash_lock_test).
//
// It elects the best share from m_best_share_hash and the verified chain
// (verified.contains, verified.get_heads / get_index), which the compute
// thread writes under the EXCLUSIVE tracker lock (think: verified.add,
// m_best_share_hash; clean_tracker: chain.remove). Its callers are the
// stratum job builds (IO thread), the work source's version and PPLNS hooks
// and the HTTP thread; it read all of that with no lock, and asked
// m_peers.empty() (an IO-thread map) from any thread. Now: the compute thread
// reads directly (it holds the lock), any other thread under a shared
// try-lock, and while the lock is busy it gets the last VERIFIED best share
// published under the lock (never a read of the tracker). A caller already
// holding the lock passes its guard or its std::shared_lock. "Any peers?" is
// an atomic mirror of m_peers' size. advertised_best_share() keeps the same
// discipline.
//
//   [1] while another thread holds the lock exclusively and moves the best
//       share, best_share_hash() and advertised_best_share() return the
//       published one (red before: they read the half-updated tracker);
//       a failed guard, an unowned lock or a lock on another mutex get the
//       published value; a held guard / shared_lock elects under it;
//   [2] the compute thread holding the lock elects directly;
//   [3] nothing published yet, or the last answer was the raw head: ZERO
//       while busy;
//   [4] a best-share decision under the exclusive lock (publish_snapshot)
//       publishes, so a reader while the lock is still held gets the new
//       best share;
//   [5] with peers and no verified chain, ZERO; without peers, the raw head
//       (the peer-count mirror);
//   [6] readers on three threads (two electing, one advertising) against a
//       compute thread adding verified shares, moving the best share and
//       pruning the oldest shares only ever see null or a share already
//       verified when they look, and end on the compute thread's last best
//       share. ThreadSanitizer-clean (red before: the unlocked verified /
//       best reads against the prune); CI has no TSan job, so in CI it is a
//       smoke test;
//   [7] source pins: the election never touches m_peers and every m_peers
//       insert/erase stores the mirror; the constructor seeds the published
//       value after loading persisted shares; clean_tracker publishes the
//       decision before its prune; the entrypoint callers that hold the lock
//       pass it.
//
// HARNESS: plain main()/CHECK; run_best_share_hash_lock_checks() rides the
// already-allowlisted bch_embedded_block_broadcast_test executable, which
// compiles the real node.cpp.
// ---------------------------------------------------------------------------
#include <impl/bch/node.hpp>
#include <impl/bch/share.hpp>
#include <core/filesystem.hpp>
#include <core/uint256.hpp>
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <unistd.h>

#ifndef BCH_NODE_HPP_SRC
#error "BCH_NODE_HPP_SRC must be defined (path of impl/bch/node.hpp)"
#endif
#ifndef BCH_NODE_SRC
#error "BCH_NODE_SRC must be defined (path of impl/bch/node.cpp)"
#endif
#ifndef BCH_POOL_ENTRYPOINT_SRC
#error "BCH_POOL_ENTRYPOINT_SRC must be defined (path of impl/bch/pool_entrypoint.hpp)"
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

std::string hex16(const uint256& h) { return h.GetHex().substr(48); }

// The real NodeImpl (through bch::Legacy, default-constructible); the
// network side is never used.
class BestNode : public bch::Legacy
{
public:
    using bch::Legacy::handle;
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    BestNode() { this->m_chain = &this->m_tracker.chain; }

    /// A share on `prev`, in the raw chain and (optionally) verified.
    void add(const uint256& hash, const uint256& prev, bool verified = true)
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
        if (verified)
            this->m_tracker.verified.add(this->m_tracker.chain.get_share(hash));
    }
    void verify(const uint256& hash)
    {
        this->m_tracker.verified.add(this->m_tracker.chain.get_share(hash));
    }
    /// clean_tracker's removal of one share (verified borrows, chain owns).
    void prune(const uint256& hash)
    {
        if (this->m_tracker.verified.contains(hash))
            this->m_tracker.verified.remove(hash, /*owns_data=*/false);
        if (this->m_tracker.chain.contains(hash))
            this->m_tracker.chain.remove(hash);
    }
    bool is_verified(const uint256& hash) { return this->m_tracker.verified.contains(hash); }

    void set_best(const uint256& h) { this->m_best_share_hash = h; }
    void decide() { this->publish_snapshot(); }   // run_think's decision publish

    /// run_think's compute thread: this thread holds the lock exclusively.
    void become_compute_thread() { this->m_compute_thread_id.store(std::this_thread::get_id()); }

    /// An IO-thread peer entry (never dereferenced here).
    void add_peer(uint64_t nonce)
    {
        this->m_peers[nonce] = nullptr;
        this->store_peer_count();
    }
    void drop_peers()
    {
        this->m_peers.clear();
        this->store_peer_count();
    }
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
              / ("c2pool-bch-bestshare-kat-" + std::to_string(::getpid()) + "-" + std::to_string(seq++));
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

// Runs `body` on a thread that holds the tracker lock exclusively; `body`
// runs before the hold is announced. Returns once the hold is announced; the
// destructor releases it and joins.
class ExclusiveHolder
{
public:
    template <typename F>
    ExclusiveHolder(BestNode& node, F body, bool as_compute = false)
        : m_thread([this, &node, body, as_compute] {
              if (as_compute)
                  node.become_compute_thread();
              std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
              body();
              m_holding = true;
              while (!m_release.load())
                  std::this_thread::yield();
          })
    {
        while (!m_holding.load())
            std::this_thread::yield();
    }
    ~ExclusiveHolder() { release(); }
    void release()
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

// [1] While another thread holds the lock exclusively and changes the best
// share, a reader gets the best share published under the lock, not a read of
// the tracker mid-update.
void BusyLockServesThePublishedBest()
{
    PrivateDataDir dir;
    BestNode node;
    for (uint64_t i = 1; i <= 20; ++i)
        node.add(H(i), i == 1 ? uint256() : H(i - 1));
    node.set_best(H(20));
    REQUIRE(node.best_share_hash() == H(20), "lock free: elected under the shared lock");

    {
        ExclusiveHolder hold(node, [&] {
            node.add(H(21), H(20));
            node.set_best(H(21));   // think() moved the best share
        });
        CHECK(node.best_share_hash() == H(20),
              "read the tracker while another thread held it exclusively: "
              << hex16(node.best_share_hash()));
        CHECK(node.advertised_best_share() == H(20),
              "the advert read the tracker while another thread held it exclusively");
        {
            auto guard = node.read_tracker();
            CHECK(!guard, "the guard must fail while the lock is held exclusively");
            CHECK(node.best_share_hash(guard) == H(20), "a failed guard must not read the tracker");
        }
        {
            std::shared_lock<std::shared_mutex> lk(node.tracker_mutex(), std::defer_lock);
            CHECK(node.best_share_hash(lk) == H(20), "an unowned lock must not read the tracker");
        }
        {
            std::shared_mutex other;
            std::shared_lock<std::shared_mutex> lk(other);
            CHECK(node.best_share_hash(lk) == H(20), "a lock on another mutex must not read the tracker");
        }
    }

    CHECK(node.best_share_hash() == H(21), "lock free again: the new best share");
    CHECK(node.advertised_best_share() == H(21), "lock free again: the advert is the new best share");
    {
        auto guard = node.read_tracker();
        REQUIRE(static_cast<bool>(guard), "the guard is free");
        CHECK(node.best_share_hash(guard) == H(21), "elected under the caller's own guard");
    }
    {
        std::shared_lock<std::shared_mutex> lk(node.tracker_mutex());
        CHECK(node.best_share_hash(lk) == H(21), "elected under the caller's own shared_lock");
    }
}

// [2] The compute thread holds the lock exclusively: it elects directly (a
// shared try-lock of its own lock would fail, or worse).
void ComputeThreadElectsDirectly()
{
    PrivateDataDir dir;
    BestNode node;
    for (uint64_t i = 1; i <= 5; ++i)
        node.add(H(i), i == 1 ? uint256() : H(i - 1));
    node.set_best(H(5));
    REQUIRE(node.best_share_hash() == H(5), "published 5");

    uint256 seen, advert;
    {
        ExclusiveHolder hold(node, [&] {
            node.add(H(6), H(5));
            node.set_best(H(6));
            // The advert first: the published value is still 5 here, so a
            // try-lock fallback would answer 5, not the compute thread's 6.
            advert = node.advertised_best_share();
            seen = node.best_share_hash();
        }, /*as_compute=*/true);
    }
    CHECK(seen == H(6), "the compute thread got " << hex16(seen) << ", not its own decision");
    CHECK(advert == H(6), "the compute thread's advert got " << hex16(advert));
}

// [3] Before any verified best share was published, a busy lock gives ZERO
// (no work on an unknown head), never the raw chain.
void NothingPublishedYetGivesZeroWhileBusy()
{
    PrivateDataDir dir;
    BestNode node;
    node.add(H(1), uint256(), /*verified=*/false);
    {
        ExclusiveHolder hold(node, [] {});
        CHECK(node.best_share_hash() == uint256::ZERO, "busy, nothing published");
        CHECK(node.advertised_best_share() == uint256::ZERO, "busy, nothing published (advert)");
    }
    CHECK(node.best_share_hash() == H(1), "genesis, no peers: the raw head, under the lock");
    {
        // The raw head is not a verified answer: it is never the busy value.
        ExclusiveHolder hold(node, [] {});
        CHECK(node.best_share_hash() == uint256::ZERO,
              "busy after an unverified answer: " << hex16(node.best_share_hash()));
    }
}

// [4] A best-share decision made under the exclusive lock is published with
// it: a reader while the compute thread still holds the lock (clean_tracker's
// prune after its Step 1, run_think before it releases) gets the new best
// share, not the one some reader published before.
void DecisionUnderTheLockIsPublished()
{
    PrivateDataDir dir;
    BestNode node;
    for (uint64_t i = 1; i <= 10; ++i)
        node.add(H(i), i == 1 ? uint256() : H(i - 1));
    node.set_best(H(10));
    REQUIRE(node.best_share_hash() == H(10), "a reader published 10");

    uint256 during;
    {
        ExclusiveHolder hold(node, [&] {
            node.add(H(11), H(10));
            node.set_best(H(11));   // think() picks 11
            node.decide();          // publish_snapshot
        }, /*as_compute=*/true);
        during = node.best_share_hash();
    }
    CHECK(during == H(11), "while the lock was held after the decision: " << hex16(during));
    CHECK(node.best_share_hash() == H(11), "after");
}

// [5] "Any peers?" comes from the mirror: with peers and no verified chain,
// ZERO (never a MAX_TARGET head); without peers, the raw head.
void PeerMirrorGatesTheRawHead()
{
    PrivateDataDir dir;
    BestNode node;
    node.add(H(1), uint256(), /*verified=*/false);
    node.add(H(2), H(1), /*verified=*/false);
    CHECK(node.best_share_hash() == H(2), "no peers: the raw head");
    node.add_peer(7);
    CHECK(node.best_share_hash() == uint256::ZERO, "peers, no verified chain: ZERO");
    node.drop_peers();
    CHECK(node.best_share_hash() == H(2), "no peers again: the raw head");
}

// [5b] think()'s best share is not verified yet: the election falls back
// to the best verified head by work, and that answer is published like any
// verified one. A busy reader gets it, not ZERO.
void VerifiedFallbackIsPublished()
{
    PrivateDataDir dir;
    BestNode node;
    for (uint64_t i = 1; i <= 10; ++i)
        node.add(H(i), i == 1 ? uint256() : H(i - 1));
    node.add(H(11), H(10), /*verified=*/false);
    node.set_best(H(11));   // think() picked a head that is not verified
    REQUIRE(node.best_share_hash() == H(10), "lock free: the best verified head by work");
    {
        ExclusiveHolder hold(node, [] {});
        CHECK(node.best_share_hash() == H(10),
              "busy after a verified fallback answer: " << hex16(node.best_share_hash()));
        CHECK(node.advertised_best_share() == H(10),
              "busy after a verified fallback answer (advert): " << hex16(node.advertised_best_share()));
    }
}

// [5c] The verified set empties (clean_tracker, drop-tails) after a verified
// best share was published: the next election clears the published value. A
// busy reader gets ZERO, never a hash whose share is gone.
void EmptiedVerifiedSetClearsThePublishedValue()
{
    PrivateDataDir dir;
    BestNode node;
    for (uint64_t i = 1; i <= 5; ++i)
        node.add(H(i), i == 1 ? uint256() : H(i - 1));
    node.set_best(H(5));
    REQUIRE(node.best_share_hash() == H(5), "published 5");
    {
        ExclusiveHolder hold(node, [&] {
            for (uint64_t i = 5; i >= 1; --i)
                node.prune(H(i));   // every verified share removed under the lock
        });
    }
    node.add_peer(7);
    CHECK(node.best_share_hash() == uint256::ZERO, "lock free, peers, no verified chain: ZERO");
    {
        ExclusiveHolder hold(node, [] {});
        CHECK(node.best_share_hash() == uint256::ZERO,
              "busy after the verified set emptied: " << hex16(node.best_share_hash()));
        CHECK(node.advertised_best_share() == uint256::ZERO,
              "busy after the verified set emptied (advert): " << hex16(node.advertised_best_share()));
    }
    node.drop_peers();
}

// [6] Three reader threads (a stratum job build, a web hook with its read
// guard, the version advert) against the compute thread adding verified
// shares, moving the best share, sometimes onto a share not verified yet (the
// fallback walks the verified heads), and pruning the oldest share every 5th
// round (clean_tracker's chain.remove under a reader: the crash class).
void ReadersAgainstTheComputeThread()
{
    PrivateDataDir dir;
    BestNode node;
    constexpr uint64_t kInitial = 50, kRounds = 300;
    for (uint64_t i = 1; i <= kInitial; ++i)
        node.add(H(i), i == 1 ? uint256() : H(i - 1));
    node.set_best(H(kInitial));

    // The shares verified so far, kept by the compute thread as it verifies
    // (under the exclusive lock, before it releases it). A best share a
    // reader gets must already be in it when the reader looks.
    std::mutex vmtx;
    std::set<uint256> verified_now;
    for (uint64_t i = 1; i <= kInitial; ++i)
        verified_now.insert(H(i));
    auto mark_verified = [&](const uint256& h) {
        node.verify(h);
        std::lock_guard<std::mutex> lk(vmtx);
        verified_now.insert(h);
    };

    std::atomic<bool> done{false};
    std::atomic<bool> writer_waiting{false};
    std::atomic<int> readers_started{0};
    uint64_t oldest = 1;
    std::thread compute([&] {
        node.become_compute_thread();
        while (readers_started.load() < 3)
            std::this_thread::yield();
        for (uint64_t r = 1; r <= kRounds; ++r) {
            writer_waiting = true;
            std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
            writer_waiting = false;
            const uint64_t h = kInitial + r;
            // Every 3rd share reaches the raw chain one round before it is
            // verified, and think() picks it at once (best not verified yet).
            node.add(H(h), H(h - 1), /*verified=*/false);
            node.set_best(H(h));
            if (r % 3 == 1 && r > 1)   // last round's share, parent first
                mark_verified(H(h - 1));
            if (r % 3 != 0)
                mark_verified(H(h));
            if (r % 5 == 0 && h - oldest > kInitial / 2)
                node.prune(H(oldest++));   // the tail, under the lock
            node.decide();
            (void)node.best_share_hash();   // the compute thread reads directly
            lk.unlock();
            std::this_thread::yield();
        }
        // Verify whatever is left so the end state is fully verified. Shares
        // below `oldest` were pruned from both chains: they are not there to
        // verify (marking one throws "Hash out of chain!").
        writer_waiting = true;
        std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
        writer_waiting = false;
        for (uint64_t i = std::max<uint64_t>(oldest, kInitial + 1); i <= kInitial + kRounds; ++i)
            if (!node.is_verified(H(i)))
                mark_verified(H(i));
        node.decide();
        lk.unlock();
        done = true;
    });

    std::atomic<int> bad{0}, nonnull{0}, calls{0};
    auto reader = [&](int mode) {
        ++readers_started;
        while (!done.load()) {
            if (writer_waiting.load()) {
                std::this_thread::yield();
                continue;
            }
            uint256 b;
            if (mode == 1) {
                auto guard = node.read_tracker();
                b = node.best_share_hash(guard);
            } else if (mode == 2) {
                b = node.advertised_best_share();
                ++calls;
                continue;   // the advert may name an unverified head
            } else {
                b = node.best_share_hash();
            }
            ++calls;
            if (!b.IsNull()) {
                ++nonnull;
                std::lock_guard<std::mutex> lk(vmtx);
                if (!verified_now.contains(b))
                    ++bad;
            }
        }
    };
    std::thread stratum(reader, 0), web(reader, 1), advert(reader, 2);
    compute.join();
    stratum.join();
    web.join();
    advert.join();

    CHECK(bad.load() == 0, bad.load() << " best shares that were not verified yet");
    CHECK(nonnull.load() > 0, "no reader got a best share");
    CHECK(calls.load() > 0, "the readers never ran");
    CHECK(node.best_share_hash() == H(kInitial + kRounds), "the compute thread's last best share");
    CHECK(oldest > 1, "the compute thread never pruned");
}

// ---------------------------------------------------------------------------
// [7] Source pins.
// ---------------------------------------------------------------------------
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

std::size_t count_of(const std::string& s, const std::string& what)
{
    std::size_t n = 0;
    for (auto p = s.find(what); p != std::string::npos; p = s.find(what, p + 1))
        ++n;
    return n;
}

void ElectionNeverTouchesThePeerMap()
{
    const auto src = read_file(BCH_NODE_SRC);
    const auto elect = function_body(src, "uint256 NodeImpl::best_share_hash_locked(bool& verified)");
    REQUIRE(!elect.empty(), "best_share_hash_locked found");
    CHECK(elect.find("m_peers") == std::string::npos,
          "the election reads the IO-thread map m_peers (use m_peer_count)");
    CHECK(elect.find("m_peer_count.load(") != std::string::npos, "the election asks the mirror");

    // Every m_peers insert and erase stores the mirror before its function ends.
    std::size_t sites = 0;
    for (const char* op : {"m_peers[", "m_peers.erase(", "m_peers.emplace(", "m_peers.insert(", "m_peers.clear("}) {
        for (auto p = src.find(op); p != std::string::npos; p = src.find(op, p + 1)) {
            const auto line = src.rfind('\n', p);
            if (src.substr(line + 1, p - line - 1).find("//") != std::string::npos)
                continue;   // a comment
            ++sites;
            const auto end = src.find("\n}\n", p);
            const auto store = src.find("store_peer_count();", p);
            CHECK(store != std::string::npos && store < end,
                  op << " at offset " << p << " is not followed by store_peer_count()");
        }
    }
    CHECK(sites == 3, "m_peers insert/erase sites in node.cpp: " << sites);
    // node.hpp mutates m_peers nowhere (its inline members only read it).
    const auto hpp = read_file(BCH_NODE_HPP_SRC);
    for (const char* op : {"m_peers[", "m_peers.erase(", "m_peers.emplace(", "m_peers.insert(", "m_peers.clear("})
        CHECK(hpp.find(op) == std::string::npos, "node.hpp mutates m_peers: " << op);
    // refuse_duplicate erases from m_peers too (pool/peer_link_rule.hpp).
    const auto ver = function_body(src, "NodeImpl::handle_version(");
    const auto rd = ver.find("refuse_duplicate(");
    const auto ret = ver.find("return std::nullopt;", rd);
    const auto st = ver.find("store_peer_count();", rd);
    CHECK(rd != std::string::npos && st != std::string::npos && st < ret,
          "the refused-duplicate branch stores the mirror before it returns");
}

void DecisionsArePublishedUnderTheLock()
{
    const auto hpp = read_file(BCH_NODE_HPP_SRC);
    const auto load = hpp.find("        load_persisted_shares();\n");
    const auto seed = hpp.find("(void)best_share_hash_and_publish();", load);
    const auto next = hpp.find("m_tracker.m_on_share_verified", load);
    CHECK(load != std::string::npos && seed != std::string::npos && seed < next,
          "the constructor seeds the published value right after loading persisted shares");
    const auto ps = hpp.find("void publish_snapshot() {");
    REQUIRE(ps != std::string::npos, "publish_snapshot found");
    const auto ps_end = hpp.find("\n    }\n", ps);
    const auto pub = hpp.find("best_share_hash_and_publish();", ps);
    CHECK(pub != std::string::npos && pub < ps_end, "publish_snapshot publishes the decision");

    const auto src = read_file(BCH_NODE_SRC);
    const auto clean = function_body(src, "void NodeImpl::clean_tracker()");
    REQUIRE(!clean.empty(), "clean_tracker found");
    const auto set = clean.find("m_best_share_hash = result.best;");
    const auto prune = clean.find("Steps 2-3: Prune");
    const auto cpub = clean.find("best_share_hash_and_publish();", set);
    CHECK(set != std::string::npos && prune != std::string::npos && cpub < prune,
          "clean_tracker's Step 1 publishes the decision before the prune");

    // notify_local_share's inline verify (IO thread, exclusive try-lock)
    // grows the verified set: it publishes inside that lock's scope.
    const auto nls = function_body(src, "void NodeImpl::notify_local_share(");
    REQUIRE(!nls.empty(), "notify_local_share found");
    const auto av = nls.find("m_tracker.attempt_verify(share_hash);");
    const auto npub = nls.find("(void)best_share_hash_and_publish();", av);
    const auto scope_end = nls.find("\n    }\n", av);
    CHECK(av != std::string::npos && npub != std::string::npos && npub < scope_end,
          "notify_local_share publishes after its inline verify, under its lock");

    const auto best = function_body(src, "uint256 NodeImpl::best_share_hash()");
    CHECK(best.find("is_compute_thread()") != std::string::npos
              && best.find("std::try_to_lock") != std::string::npos
              && best.find("published_best_share()") != std::string::npos,
          "best_share_hash(): compute thread direct, else a shared try-lock, else the published value");
    const auto adv = function_body(src, "uint256 NodeImpl::advertised_best_share()");
    const auto lock = adv.find("lock.try_lock()");
    const auto read = adv.find("if (!m_best_share_hash.IsNull())");
    CHECK(lock != std::string::npos && read != std::string::npos && lock < read,
          "advertised_best_share() reads the tracker after its try-lock");
}

void EntrypointCallersPassTheirLock()
{
    const auto src = read_file(BCH_POOL_ENTRYPOINT_SRC);
    CHECK(count_of(src, "node.best_share_hash(lk)") == 2,
          "derive_author_version and the PPLNS hook elect under their shared_lock");
    CHECK(count_of(src, "node.best_share_hash(guard)") == 3,
          "the HTTP hooks elect under their read guard");
    CHECK(count_of(src, "node.best_share_hash()") == 3,
          "three callers hold no lock and let best_share_hash() take it");
    CHECK(count_of(src, "return node.best_share_hash(); }") == 1,
          "the work source hook takes the lock itself");
    CHECK(count_of(src, "const uint256 best = node.best_share_hash();") == 1,
          "the settle timer reads the best share before it takes its lock");
    CHECK(count_of(src, "const uint256 best_now = node.best_share_hash();") == 1,
          "create_share_fn reads the best share before its try-lock");
    const auto dav = src.find("auto derive_author_version");
    const auto lk = src.find("std::shared_lock<std::shared_mutex> lk(node.tracker_mutex());", dav);
    const auto el = src.find("node.best_share_hash(lk)", dav);
    CHECK(dav != std::string::npos && lk < el, "derive_author_version takes the lock before it elects");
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

int run_best_share_hash_lock_checks()
{
    g_failures = 0;
    run_case("BusyLockServesThePublishedBest", BusyLockServesThePublishedBest);
    run_case("ComputeThreadElectsDirectly", ComputeThreadElectsDirectly);
    run_case("NothingPublishedYetGivesZeroWhileBusy", NothingPublishedYetGivesZeroWhileBusy);
    run_case("DecisionUnderTheLockIsPublished", DecisionUnderTheLockIsPublished);
    run_case("PeerMirrorGatesTheRawHead", PeerMirrorGatesTheRawHead);
    run_case("VerifiedFallbackIsPublished", VerifiedFallbackIsPublished);
    run_case("EmptiedVerifiedSetClearsThePublishedValue", EmptiedVerifiedSetClearsThePublishedValue);
    run_case("ReadersAgainstTheComputeThread", ReadersAgainstTheComputeThread);
    run_case("ElectionNeverTouchesThePeerMap", ElectionNeverTouchesThePeerMap);
    run_case("DecisionsArePublishedUnderTheLock", DecisionsArePublishedUnderTheLock);
    run_case("EntrypointCallersPassTheirLock", EntrypointCallersPassTheirLock);
    if (g_failures == 0)
        std::cout << "best_share_hash_lock: ALL PASS\n";
    else
        std::cerr << "best_share_hash_lock: " << g_failures << " FAILURE(S)\n";
    return g_failures;
}
